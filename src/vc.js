/**
 * VerifiableAgentGuard — W3C Verifiable Credentials v2.0 & Zero-PII Selective Disclosure Engine
 *
 * Issues Ed25519-signed Autonomous Agent Delegation Credentials whose on-wire envelope
 * contains ZERO raw PII. All sensitive principal claims (`principal_email`, `principal_tax_id`,
 * `principal_legal_name`, `kyb_registry_ref`) and enforceable policy claims (`is_kyb_verified`,
 * `spend_limit_usd`, `pii_allowed`, `allowed_scopes`) are committed into an HKDF-salted Merkle
 * root. Agents disclose ONLY the minimum required policy attributes with Merkle inclusion proofs
 * and a holder-signed challenge-bound Verifiable Presentation.
 *
 * Supports Cloudflare KV (`TELEMETRY_KV`) for persistent Authority DID stability and cross-isolate
 * revocation enforcement, while remaining 100% self-contained in memory during unit tests.
 */

import {
  buildSaltedClaimMerkleTree,
  bytesToHex,
  canonicalize,
  deriveT3nAlias,
  didKeyToPublicKeyBytes,
  extractMerkleProof,
  generateEd25519Identity,
  importEd25519PrivateKeyFromJwk,
  importEd25519PublicKeyFromDid,
  randomId,
  resolveDidDocument,
  sha256Hex,
  signCanonicalObject,
  verifyCanonicalObjectSignature,
  verifyClaimMerkleProof,
} from "./crypto.js";

const RAW_PII_ENVELOPE_PATTERNS = [
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/,
  /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/,
  /\b\d{6}-[1-4]\d{6}\b/,
  /-----BEGIN\s+[A-Z0-9\s]*PRIVATE\s+KEY-----/i,
  /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/,
];

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseNowMs(nowIso) {
  if (nowIso === null || nowIso === undefined || nowIso === "") {
    return Date.now();
  }
  if (typeof nowIso !== "string") {
    throw Object.assign(new Error("nowIso must be a valid ISO-8601 timestamp string"), { status: 400 });
  }
  const ms = Date.parse(nowIso);
  if (!Number.isFinite(ms)) {
    throw Object.assign(new Error("Invalid nowIso timestamp"), { status: 400 });
  }
  return ms;
}

async function verifyProofEnvelopeMetadata(unsignedDoc, proof, expectedSignerDid) {
  if (!isPlainObject(proof)) return false;
  if (typeof proof.verificationMethod === "string" && !proof.verificationMethod.startsWith(`${expectedSignerDid}#`)) {
    return false;
  }
  if (typeof proof.payloadSha256 === "string") {
    const expectedHash = await sha256Hex(canonicalize(unsignedDoc));
    if (proof.payloadSha256 !== expectedHash) return false;
  }
  return true;
}

const AUTHORITY_KV_KEY = "vag:authority:demo:v1";
const REVOKED_KV_PREFIX = "vag:revoked:";

export const SENSITIVE_PII_CLAIM_KEYS = new Set([
  "principal_email",
  "principal_tax_id",
  "principal_legal_name",
  "kyb_registry_ref",
  "principal_phone",
  "beneficial_owner_id",
]);

export const DEFAULT_DISCLOSABLE_POLICY_KEYS = [
  "is_kyb_verified",
  "spend_limit_usd",
  "pii_allowed",
  "allowed_scopes",
  "delegation_tier",
  "jurisdiction",
];

// Cached authority identity per isolate (hydrated from TELEMETRY_KV when bound)
let cachedAuthority = null;
let cachedAuthorityFromKv = false;

// In-isolate instant revocation registry (augmented by KV + portable signed revocation receipts)
const revokedCredentialMap = new Map();

async function hydrateIdentityFromJwk(stored) {
  const privateKey = await importEd25519PrivateKeyFromJwk(stored.privateKeyJwk);
  const publicKey = await importEd25519PublicKeyFromDid(stored.did);
  const rawPublicKey = didKeyToPublicKeyBytes(stored.did);
  const t3nAlias = stored.t3nAlias || (await deriveT3nAlias(rawPublicKey));
  return {
    did: stored.did,
    t3nAlias,
    publicKeyMultibase: stored.did.slice("did:key:".length),
    publicKeyHex: bytesToHex(rawPublicKey),
    publicKeyJwk: stored.publicKeyJwk,
    privateKeyJwk: stored.privateKeyJwk,
    keyPair: { publicKey, privateKey },
  };
}

/**
 * Returns the canonical Ed25519 Authority identity. When `env.TELEMETRY_KV` is bound,
 * generates once and persists in Cloudflare KV so the Authority `did:key` and `did:t3n`
 * remain stable across all global edge isolates and cold starts.
 */
export async function getAuthorityIdentity(env = null) {
  const kv = env?.TELEMETRY_KV;
  if (cachedAuthority && (!kv || cachedAuthorityFromKv)) {
    return cachedAuthority;
  }

  if (kv) {
    try {
      const existing = await kv.get(AUTHORITY_KV_KEY, "json");
      if (existing?.did && existing?.privateKeyJwk) {
        cachedAuthority = await hydrateIdentityFromJwk(existing);
        cachedAuthorityFromKv = true;
        return cachedAuthority;
      }
    } catch {
      // Fall through to generate fresh authority identity
    }
  }

  const fresh = await generateEd25519Identity();
  cachedAuthority = fresh;

  if (kv) {
    try {
      await kv.put(
        AUTHORITY_KV_KEY,
        JSON.stringify({
          did: fresh.did,
          t3nAlias: fresh.t3nAlias,
          publicKeyJwk: fresh.publicKeyJwk,
          privateKeyJwk: fresh.privateKeyJwk,
          createdAt: new Date().toISOString(),
        })
      );
      cachedAuthorityFromKv = true;
    } catch {
      cachedAuthorityFromKv = false;
    }
  }
  return fresh;
}

export function getRevocationRegistrySnapshot() {
  return Array.from(revokedCredentialMap.values());
}

export function isRevokedInRegistry(credentialId) {
  return revokedCredentialMap.has(credentialId);
}

export async function getRevocationRecordPersisted(credentialId, env = null) {
  if (!credentialId || typeof credentialId !== "string") return null;
  if (revokedCredentialMap.has(credentialId)) return revokedCredentialMap.get(credentialId);
  const kv = env?.TELEMETRY_KV;
  if (!kv) return null;
  try {
    const val = await kv.get(`${REVOKED_KV_PREFIX}${credentialId}`, "json");
    if (val && val.credentialId === credentialId) {
      revokedCredentialMap.set(credentialId, val);
      return val;
    }
  } catch {
    return null;
  }
  return null;
}

export async function isRevokedPersisted(credentialId, env = null) {
  return Boolean(await getRevocationRecordPersisted(credentialId, env));
}

export function clearRevocationRegistryForTests() {
  revokedCredentialMap.clear();
  cachedAuthority = null;
  cachedAuthorityFromKv = false;
}

/**
 * Strips the signature proof block so signing & verification always operate on the exact
 * canonical unsigned document.
 */
function stripProof(doc) {
  const { proof, ...unsigned } = doc;
  return unsigned;
}

/**
 * Issues a real W3C VC v2.0 Autonomous Agent Delegation Credential with zero raw PII on-wire.
 */
export async function issueAgentCredential(options = {}, customAuthority = null, env = null) {
  const authority = customAuthority || (await getAuthorityIdentity(env));
  const holder = options.holderIdentity || (await generateEd25519Identity());

  const now = new Date();
  const ttlHours =
    typeof options.ttlHours === "number" && Number.isFinite(options.ttlHours) && options.ttlHours > 0
      ? Math.min(options.ttlHours, 8760)
      : 24;
  const validFrom = options.validFrom || now.toISOString();
  const validUntil =
    options.validUntil || new Date(now.getTime() + ttlHours * 3600 * 1000).toISOString();

  const credentialId = options.credentialId || `urn:uuid:${randomId("t3vc", 14)}`;
  const agentName = String(options.agentName || "FinOps-SecFilings-Agent-01").slice(0, 80);

  const spendLimitUsd =
    typeof options.spendLimitUsd === "number" && Number.isFinite(options.spendLimitUsd) && options.spendLimitUsd >= 0
      ? Number(options.spendLimitUsd)
      : 25;

  const allowedScopes =
    Array.isArray(options.allowedScopes) && options.allowedScopes.length > 0
      ? options.allowedScopes.map((s) => String(s).trim()).filter(Boolean)
      : ["read:sec_filings", "execute:max_usd_25", "verify:peer_vc"];

  const piiAllowed = Boolean(options.piiAllowed === true);
  const isKybVerified = options.isKybVerified !== false;
  const jurisdiction = String(options.jurisdiction || "US-KR-GLOBAL").slice(0, 40);
  const delegationTier = String(options.delegationTier || "tier_2_bounded").slice(0, 40);

  // Full private + policy claims committed into the salted Merkle tree.
  // Sensitive principal PII stays ONLY in the agent's local `claimVault`, NEVER in `credential`.
  const allClaims = {
    agent_name: agentName,
    allowed_scopes: allowedScopes,
    delegation_tier: delegationTier,
    is_kyb_verified: isKybVerified,
    jurisdiction,
    kyb_registry_ref: String(options.kybRegistryRef || "KR-BIZ-145-65-00656-VERIFIED"),
    pii_allowed: piiAllowed,
    principal_email: String(options.principalEmail || "compliance-ops@webinstudio.example"),
    principal_legal_name: String(options.principalLegalName || "Webin Studio Institutional Desk"),
    principal_tax_id: String(options.principalTaxId || "145-65-00656"),
    spend_limit_usd: spendLimitUsd,
  };

  const merkleTree = await buildSaltedClaimMerkleTree(allClaims, credentialId);
  const statusListIndex = crypto.getRandomValues(new Uint32Array(1))[0] % 65536;

  const unsignedCredential = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://w3id.org/security/data-integrity/v2",
      "https://terminal3.io/ns/agent-trust/v1",
    ],
    id: credentialId,
    type: ["VerifiableCredential", "AutonomousAgentDelegationCredential"],
    issuer: authority.did,
    validFrom,
    validUntil,
    credentialStatus: {
      id: `https://verifiable-agent-guard.thenthenthen.workers.dev/api/vc/status#${statusListIndex}`,
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: String(statusListIndex),
    },
    credentialSubject: {
      id: holder.did,
      t3nAlias: holder.t3nAlias,
      agentName,
      zeroPiiEnvelope: true,
      commitmentScheme: merkleTree.algorithm,
      claimsMerkleRoot: merkleTree.root,
      committedClaimCount: merkleTree.leafCount,
      committedClaimKeys: merkleTree.sortedKeys,
      shieldedPiiKeys: merkleTree.sortedKeys.filter((k) => SENSITIVE_PII_CLAIM_KEYS.has(k)),
    },
  };

  const { signature, payloadHash } = await signCanonicalObject(unsignedCredential, authority.keyPair.privateKey);
  const credential = {
    ...unsignedCredential,
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      created: now.toISOString(),
      verificationMethod: `${authority.did}#${authority.publicKeyMultibase}`,
      proofPurpose: "assertionMethod",
      payloadSha256: payloadHash,
      proofValue: signature,
    },
  };

  const merkleProofs = {};
  for (const key of merkleTree.sortedKeys) {
    merkleProofs[key] = extractMerkleProof(merkleTree, key);
  }

  const claimVault = {
    credentialId,
    claimsMerkleRoot: merkleTree.root,
    claims: allClaims,
    salts: merkleTree.salts,
    merkleProofs,
    holderDid: holder.did,
    holderT3nAlias: holder.t3nAlias,
    holderPrivateKeyJwk: holder.privateKeyJwk,
  };

  return {
    credential,
    claimVault,
    issuerDid: authority.did,
    issuerT3nAlias: authority.t3nAlias,
    holderDid: holder.did,
    holderT3nAlias: holder.t3nAlias,
    summary: {
      credentialId,
      claimsMerkleRoot: merkleTree.root,
      totalCommittedClaims: merkleTree.leafCount,
      shieldedPiiCount: unsignedCredential.credentialSubject.shieldedPiiKeys.length,
      zeroPiiOnWire: true,
    },
  };
}

/**
 * Revokes a credential in the live isolate registry + Cloudflare KV AND produces a
 * cryptographically signed portable Revocation Receipt verifiable across stateless isolates.
 */
export async function revokeCredential(
  { credentialId, reason = "PRINCIPAL_REVOKED_DELEGATION" },
  customAuthority = null,
  env = null
) {
  if (!credentialId || typeof credentialId !== "string") {
    throw new Error("credentialId is required");
  }
  const authority = customAuthority || (await getAuthorityIdentity(env));
  const revokedAt = new Date().toISOString();
  const unsignedReceipt = {
    type: "CredentialRevocationReceipt",
    credentialId,
    reason: String(reason).slice(0, 120),
    revokedAt,
    revokedBy: authority.did,
  };
  const { signature, payloadHash } = await signCanonicalObject(unsignedReceipt, authority.keyPair.privateKey);
  const revocationProof = {
    ...unsignedReceipt,
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      verificationMethod: `${authority.did}#${authority.publicKeyMultibase}`,
      payloadSha256: payloadHash,
      proofValue: signature,
    },
  };

  revokedCredentialMap.set(credentialId, revocationProof);
  if (env?.TELEMETRY_KV) {
    try {
      await env.TELEMETRY_KV.put(
        `${REVOKED_KV_PREFIX}${credentialId}`,
        JSON.stringify(revocationProof)
      );
    } catch {
      // Portable revocationProof still protects callers even if KV write fails
    }
  }
  return revocationProof;
}

/**
 * Verifies a portable signed Revocation Receipt if provided by caller/client.
 * When `expectedIssuerDid` is supplied, enforces that only the credential's own issuer
 * can produce a valid revocation receipt (preventing third-party revocation spoofing).
 */
export async function verifyRevocationProof(revocationProof, expectedCredentialId, expectedIssuerDid = null) {
  if (!isPlainObject(revocationProof)) return false;
  if (revocationProof.type !== "CredentialRevocationReceipt") return false;
  if (typeof expectedCredentialId !== "string" || !expectedCredentialId || revocationProof.credentialId !== expectedCredentialId) {
    return false;
  }
  if (!revocationProof.proof?.proofValue || typeof revocationProof.revokedBy !== "string") return false;
  if (expectedIssuerDid && revocationProof.revokedBy !== expectedIssuerDid) return false;
  const unsigned = stripProof(revocationProof);
  const metaOk = await verifyProofEnvelopeMetadata(unsigned, revocationProof.proof, revocationProof.revokedBy);
  if (!metaOk) return false;
  return verifyCanonicalObjectSignature(unsigned, revocationProof.proof.proofValue, revocationProof.revokedBy);
}

/**
 * Statelessly verifies a W3C Ed25519 Agent Delegation Credential.
 */
export async function verifyAgentCredential({
  credential,
  revokedIds = [],
  revocationProof = null,
  nowIso = null,
  env = null,
}) {
  const checks = [];
  const reasons = [];

  if (!isPlainObject(credential)) {
    return {
      valid: false,
      reasons: ["MISSING_CREDENTIAL"],
      checks: [{ name: "credential_structure", passed: false, detail: "Credential payload missing" }],
    };
  }

  const nowMs = parseNowMs(nowIso);
  const issuerDid = credential.issuer;
  const subjectObj = isPlainObject(credential.credentialSubject) ? credential.credentialSubject : null;
  const subjectDid = subjectObj?.id;
  const credentialId = typeof credential.id === "string" && credential.id.trim() ? credential.id : null;
  const proofValue = credential.proof?.proofValue;

  const hasValidType = Array.isArray(credential.type) && credential.type.includes("VerifiableCredential");
  let subjectDidValid = false;
  if (typeof subjectDid === "string" && !subjectDid.includes("#")) {
    try {
      didKeyToPublicKeyBytes(subjectDid);
      subjectDidValid = true;
    } catch {
      subjectDidValid = false;
    }
  }
  if (!credentialId || !hasValidType || !subjectObj || !subjectDidValid) {
    reasons.push("MALFORMED_CREDENTIAL_STRUCTURE");
    checks.push({
      name: "credential_structure",
      passed: false,
      detail: "Credential must include string id, VerifiableCredential type, and valid Ed25519 did:key subject",
    });
  }

  // 1. DID Resolution
  let didDocument = null;
  try {
    if (typeof issuerDid !== "string" || issuerDid.includes("#")) {
      throw new Error("Issuer DID must be a bare did:key identifier");
    }
    didDocument = await resolveDidDocument(issuerDid);
    checks.push({ name: "issuer_did_resolution", passed: true, detail: `Resolved ${issuerDid}` });
  } catch (err) {
    reasons.push("INVALID_ISSUER_DID");
    checks.push({ name: "issuer_did_resolution", passed: false, detail: err.message });
  }

  // 2. Ed25519 Signature & Proof Envelope Verification
  let signatureValid = false;
  if (didDocument && typeof proofValue === "string") {
    const unsigned = stripProof(credential);
    const metaOk = await verifyProofEnvelopeMetadata(unsigned, credential.proof, issuerDid);
    signatureValid = metaOk && (await verifyCanonicalObjectSignature(unsigned, proofValue, issuerDid));
  }
  checks.push({
    name: "ed25519_issuer_signature",
    passed: signatureValid,
    detail: signatureValid
      ? "Ed25519 DataIntegrityProof cryptographically verified against issuer did:key"
      : "Ed25519 signature verification failed (tampered payload, metadata, or mismatched key)",
  });
  if (!signatureValid) reasons.push("INVALID_ISSUER_SIGNATURE");

  // 3. Validity Window
  const validFromMs = Date.parse(credential.validFrom || "");
  const validUntilMs = Date.parse(credential.validUntil || "");
  const windowOrdered = Number.isFinite(validFromMs) && Number.isFinite(validUntilMs) && validFromMs <= validUntilMs;
  const notBeforeOk = windowOrdered && nowMs >= validFromMs - 5000;
  const notExpiredOk = windowOrdered && nowMs <= validUntilMs;
  const temporalValid = notBeforeOk && notExpiredOk;
  checks.push({
    name: "temporal_validity",
    passed: temporalValid,
    detail: temporalValid
      ? `Active until ${credential.validUntil}`
      : `Credential outside validity window (${credential.validFrom} -> ${credential.validUntil})`,
  });
  if (!temporalValid) reasons.push(notExpiredOk ? "CREDENTIAL_NOT_YET_VALID" : "CREDENTIAL_EXPIRED");

  // 4. Revocation Check (live registry + persistent KV + caller revokedIds + issuer-bound cryptographic revocationProof)
  const listedRevoked = Boolean(credentialId && Array.isArray(revokedIds) && revokedIds.includes(credentialId));
  const registryRecord = credentialId ? await getRevocationRecordPersisted(credentialId, env) : null;
  const registryOrKvRevoked = Boolean(
    registryRecord && (!issuerDid || !registryRecord.revokedBy || registryRecord.revokedBy === issuerDid)
  );
  const proofRevoked =
    revocationProof && credentialId
      ? await verifyRevocationProof(revocationProof, credentialId, issuerDid)
      : false;
  const isRevoked = listedRevoked || registryOrKvRevoked || proofRevoked;
  checks.push({
    name: "revocation_status",
    passed: !isRevoked,
    detail: isRevoked
      ? `Credential ${credentialId} is REVOKED`
      : "Credential active (not present in revocation status list)",
  });
  if (isRevoked) reasons.push("CREDENTIAL_REVOKED");

  // 5. Zero-PII On-Wire Envelope Audit
  const subjectJson = JSON.stringify(subjectObj || {});
  const hasRawPiiFieldInSubject = Object.keys(subjectObj || {}).some((k) =>
    SENSITIVE_PII_CLAIM_KEYS.has(k)
  );
  const hasRawPiiValueInSubject = RAW_PII_ENVELOPE_PATTERNS.some((re) => re.test(subjectJson));
  const merkleRoot = subjectObj?.claimsMerkleRoot;
  const zeroPiiEnvelope =
    !hasRawPiiFieldInSubject &&
    !hasRawPiiValueInSubject &&
    typeof merkleRoot === "string" &&
    /^[0-9a-f]{64}$/i.test(merkleRoot);
  checks.push({
    name: "zero_pii_envelope",
    passed: zeroPiiEnvelope,
    detail: zeroPiiEnvelope
      ? "Credential envelope contains Merkle root commitment only — zero raw PII exposed"
      : "Credential envelope failed zero-PII structural audit",
  });
  if (!zeroPiiEnvelope) reasons.push("ZERO_PII_ENVELOPE_VIOLATION");

  return {
    valid: reasons.length === 0,
    credentialId,
    issuerDid,
    subjectDid,
    claimsMerkleRoot: merkleRoot || null,
    reasons,
    checks,
    verifiedAt: new Date(nowMs).toISOString(),
  };
}

/**
 * Generates a Zero-PII Selective Disclosure Verifiable Presentation signed by the Agent Holder.
 */
export async function createSelectivePresentation({
  credential,
  claimVault,
  discloseKeys = ["is_kyb_verified", "spend_limit_usd", "pii_allowed", "allowed_scopes"],
  challenge = null,
  domain = "verifiable-agent-guard.t3n",
  allowPiiDisclosure = false,
}) {
  if (!isPlainObject(credential) || !isPlainObject(claimVault) || !isPlainObject(claimVault.claims) || !isPlainObject(claimVault.merkleProofs)) {
    throw Object.assign(new Error("Both credential and claimVault are required to build a selective presentation"), { status: 400 });
  }
  const subjectDid = credential.credentialSubject?.id;
  if (typeof subjectDid !== "string" || !subjectDid.startsWith("did:key:z")) {
    throw Object.assign(new Error("credential.credentialSubject.id must be a valid did:key identifier"), { status: 400 });
  }
  if (claimVault.holderDid && claimVault.holderDid !== subjectDid) {
    throw Object.assign(new Error("claimVault.holderDid does not match credential subject DID"), { status: 400 });
  }
  if (!Array.isArray(discloseKeys) || discloseKeys.length === 0) {
    throw Object.assign(new Error("discloseKeys must be a non-empty array"), { status: 400 });
  }

  const requestedUnique = [...new Set(discloseKeys.map((k) => String(k).trim()).filter(Boolean))];
  const blockedPiiKeys = [];
  const disclosedClaims = {};
  const disclosureProofs = {};

  for (const key of requestedUnique) {
    if (!allowPiiDisclosure && SENSITIVE_PII_CLAIM_KEYS.has(key)) {
      blockedPiiKeys.push(key);
      continue;
    }
    if (!(key in claimVault.claims) || !claimVault.merkleProofs[key]) {
      throw Object.assign(new Error(`Requested claim key is not present in claimVault: ${key}`), { status: 400 });
    }
    disclosedClaims[key] = claimVault.claims[key];
    disclosureProofs[key] = claimVault.merkleProofs[key];
  }

  if (Object.keys(disclosedClaims).length === 0) {
    throw Object.assign(
      new Error("At least one non-PII claim must remain after filtering shielded PII keys"),
      { status: 400 }
    );
  }

  const allCommittedKeys = credential.credentialSubject?.committedClaimKeys || Object.keys(claimVault.claims).sort();
  const hiddenKeys = allCommittedKeys.filter((k) => !(k in disclosedClaims));
  const hiddenPiiKeys = hiddenKeys.filter((k) => SENSITIVE_PII_CLAIM_KEYS.has(k));

  const presentationId = `urn:uuid:${randomId("t3vp", 12)}`;
  const nonce = challenge || randomId("nonce", 12);
  const created = new Date().toISOString();

  const predicates = {
    kybVerified: disclosedClaims.is_kyb_verified === true,
    spendLimitUsd: typeof disclosedClaims.spend_limit_usd === "number" ? disclosedClaims.spend_limit_usd : null,
    spendCapBoundedUnder100:
      typeof disclosedClaims.spend_limit_usd === "number" && disclosedClaims.spend_limit_usd <= 100,
    zeroPiiDisclosed: Object.keys(disclosedClaims).every((k) => !SENSITIVE_PII_CLAIM_KEYS.has(k)),
    piiShieldedCount: hiddenPiiKeys.length,
  };

  const unsignedPresentation = {
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://terminal3.io/ns/selective-disclosure/v1",
    ],
    id: presentationId,
    type: ["VerifiablePresentation", "ZeroPiiSelectiveDisclosurePresentation"],
    holder: credential.credentialSubject.id,
    holderT3nAlias: credential.credentialSubject.t3nAlias,
    challenge: nonce,
    domain,
    created,
    verifiableCredential: credential,
    selectiveDisclosure: {
      scheme: "HKDF-SHA256-Merkle-Selective-Disclosure-v1",
      claimsMerkleRoot: credential.credentialSubject.claimsMerkleRoot,
      disclosedClaims,
      disclosureProofs,
      hiddenClaimKeys: hiddenKeys,
      hiddenPiiCount: hiddenPiiKeys.length,
      blockedPiiRequests: blockedPiiKeys,
      predicates,
    },
  };

  const holderKeyRef = claimVault.holderPrivateKeyJwk;
  const { signature, payloadHash } = await signCanonicalObject(unsignedPresentation, holderKeyRef);
  const holderMultibase = credential.credentialSubject.id.slice("did:key:".length);

  return {
    ...unsignedPresentation,
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-jcs-2022",
      created,
      verificationMethod: `${credential.credentialSubject.id}#${holderMultibase}`,
      proofPurpose: "authentication",
      challenge: nonce,
      domain,
      payloadSha256: payloadHash,
      proofValue: signature,
    },
  };
}

/**
 * Independently verifies a Zero-PII Selective Disclosure Verifiable Presentation.
 */
export async function verifySelectivePresentation({
  presentation,
  expectedChallenge = null,
  revokedIds = [],
  revocationProof = null,
  nowIso = null,
  env = null,
}) {
  const checks = [];
  const reasons = [];

  if (!isPlainObject(presentation) || !isPlainObject(presentation.verifiableCredential)) {
    return {
      valid: false,
      reasons: ["MISSING_PRESENTATION"],
      checks: [{ name: "presentation_structure", passed: false, detail: "Presentation or embedded VC missing" }],
    };
  }

  const nowMs = parseNowMs(nowIso);

  // 1. Embedded VC verification
  const vcResult = await verifyAgentCredential({
    credential: presentation.verifiableCredential,
    revokedIds,
    revocationProof,
    nowIso,
    env,
  });
  checks.push({
    name: "embedded_vc_verification",
    passed: vcResult.valid,
    detail: vcResult.valid
      ? `Issuer Ed25519 VC ${vcResult.credentialId} valid`
      : `Embedded VC failed: ${vcResult.reasons.join(", ")}`,
  });
  if (!vcResult.valid) {
    reasons.push(...vcResult.reasons);
  }

  // 2. Holder binding & Ed25519 VP signature
  const subjectDid = presentation.verifiableCredential.credentialSubject?.id;
  const holderMatches = Boolean(subjectDid && presentation.holder === subjectDid);
  checks.push({
    name: "holder_subject_binding",
    passed: holderMatches,
    detail: holderMatches
      ? `Presentation holder matches VC subject (${subjectDid})`
      : "Presentation holder DID does not match VC subject DID",
  });
  if (!holderMatches) reasons.push("HOLDER_SUBJECT_MISMATCH");

  let holderSigValid = false;
  if (holderMatches && typeof presentation.proof?.proofValue === "string") {
    const unsignedVp = stripProof(presentation);
    const challengeEnvelopeConsistent =
      presentation.proof.challenge === undefined || presentation.proof.challenge === presentation.challenge;
    const metaOk =
      challengeEnvelopeConsistent &&
      (await verifyProofEnvelopeMetadata(unsignedVp, presentation.proof, presentation.holder));
    holderSigValid =
      metaOk &&
      (await verifyCanonicalObjectSignature(
        unsignedVp,
        presentation.proof.proofValue,
        presentation.holder
      ));
  }
  checks.push({
    name: "ed25519_holder_signature",
    passed: holderSigValid,
    detail: holderSigValid
      ? "Holder Ed25519 presentation signature verified"
      : "Holder Ed25519 presentation signature invalid",
  });
  if (!holderSigValid) reasons.push("INVALID_HOLDER_SIGNATURE");

  // 3. Challenge binding (replay protection)
  if (expectedChallenge) {
    const challengeOk = presentation.challenge === expectedChallenge;
    checks.push({
      name: "challenge_nonce_binding",
      passed: challengeOk,
      detail: challengeOk
        ? `Challenge nonce matched (${expectedChallenge})`
        : "Challenge nonce mismatch (potential replay)",
    });
    if (!challengeOk) reasons.push("CHALLENGE_MISMATCH");
  }

  // 4. Merkle inclusion proof verification for EVERY disclosed claim
  const sd = isPlainObject(presentation.selectiveDisclosure) ? presentation.selectiveDisclosure : {};
  const expectedRoot = presentation.verifiableCredential.credentialSubject?.claimsMerkleRoot;
  const disclosedClaims = isPlainObject(sd.disclosedClaims) ? sd.disclosedClaims : {};
  const disclosureProofs = isPlainObject(sd.disclosureProofs) ? sd.disclosureProofs : {};
  const disclosedKeys = Object.keys(disclosedClaims);

  const merkleAudit = [];
  const rootConsistent =
    typeof expectedRoot === "string" &&
    /^[0-9a-f]{64}$/i.test(expectedRoot) &&
    (sd.claimsMerkleRoot === undefined || sd.claimsMerkleRoot === expectedRoot);
  let allMerkleValid = disclosedKeys.length > 0 && rootConsistent;

  for (const key of disclosedKeys) {
    const proof = disclosureProofs[key];
    const result = await verifyClaimMerkleProof({
      key,
      value: disclosedClaims[key],
      salt: proof?.salt,
      proof,
      expectedRoot,
    });
    merkleAudit.push({ key, valid: result.valid, leafHash: result.recomputedLeaf || null, reason: result.reason || null });
    if (!result.valid) {
      allMerkleValid = false;
    }
  }
  checks.push({
    name: "merkle_selective_disclosure_proofs",
    passed: allMerkleValid,
    detail: allMerkleValid
      ? `Verified ${disclosedKeys.length}/${disclosedKeys.length} salted Merkle inclusion proofs against root ${expectedRoot?.slice(0, 16)}...`
      : "One or more disclosed claims failed Merkle inclusion verification against signed root",
  });
  if (!allMerkleValid) reasons.push("INVALID_MERKLE_DISCLOSURE_PROOF");

  // 5. Zero-PII Disclosure Audit
  const leakedPiiKeys = disclosedKeys.filter((k) => SENSITIVE_PII_CLAIM_KEYS.has(k));
  const zeroPiiDisclosed = leakedPiiKeys.length === 0;
  checks.push({
    name: "zero_pii_disclosure_audit",
    passed: zeroPiiDisclosed,
    detail: zeroPiiDisclosed
      ? `0 PII fields disclosed (${(Array.isArray(sd.hiddenClaimKeys) ? sd.hiddenClaimKeys : []).length} private claims cryptographically shielded)`
      : `PII fields exposed in presentation: ${leakedPiiKeys.join(", ")}`,
  });
  if (!zeroPiiDisclosed) reasons.push("PII_DISCLOSED_IN_PRESENTATION");

  return {
    valid: reasons.length === 0,
    presentationId: presentation.id,
    credentialId: vcResult.credentialId,
    holderDid: presentation.holder,
    issuerDid: vcResult.issuerDid,
    claimsMerkleRoot: expectedRoot,
    disclosedClaims,
    hiddenClaimCount: (Array.isArray(sd.hiddenClaimKeys) ? sd.hiddenClaimKeys : []).length,
    zeroPiiDisclosed,
    merkleAudit,
    reasons: [...new Set(reasons)],
    checks,
    verifiedAt: new Date(nowMs).toISOString(),
  };
}
